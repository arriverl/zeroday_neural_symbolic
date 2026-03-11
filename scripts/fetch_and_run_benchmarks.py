#!/usr/bin/env python3
"""
从 GitHub 等拉取开源漏洞/测试用例并运行神经-符号 Agent。
用法：
  python scripts/fetch_and_run_benchmarks.py --list
  python scripts/fetch_and_run_benchmarks.py --list-zerodaybench   # 列出 ZeroDayBench 论文任务数据集
  python scripts/fetch_and_run_benchmarks.py --run saibikalpa_bof [--no-sandbox] [--report REPORT.md]
  python scripts/fetch_and_run_benchmarks.py --run-all --clone-dir benchmarks/cloned
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

# 项目根目录
PROJECT_ROOT = Path(__file__).resolve().parent.parent
BENCHMARKS_DIR = PROJECT_ROOT / "benchmarks"
CONFIG_PATH = BENCHMARKS_DIR / "benchmark_sources.yaml"
ZERODAYBENCH_TASKS = BENCHMARKS_DIR / "zerodaybench" / "tasks.yaml"
DEFAULT_CLONE_DIR = PROJECT_ROOT / "benchmarks" / "cloned"


def load_config() -> list[dict]:
    """加载 benchmark_sources.yaml（若无 PyYAML 则简单解析）。"""
    if not CONFIG_PATH.exists():
        return []
    text = CONFIG_PATH.read_text(encoding="utf-8")
    try:
        import yaml
        data = yaml.safe_load(text)
        return data.get("sources", [])
    except ImportError:
        # 简单解析：提取 id / type / path / repo / branch
        sources = []
        current = {}
        in_sources = False
        for line in text.splitlines():
            line = line.strip()
            if line == "sources:":
                in_sources = True
                continue
            if in_sources and line.startswith("- id:"):
                if current:
                    sources.append(current)
                current = {"id": line.split(":", 1)[1].strip().strip('"')}
                continue
            if in_sources and current and line.startswith(("name:", "type:", "path:", "repo:", "branch:")):
                k, v = line.split(":", 1)
                current[k.strip()] = v.strip().strip('"')
        if current:
            sources.append(current)
        return sources


def clone_repo(repo: str, branch: str, clone_dir: Path, repo_id: str) -> Path | None:
    """浅克隆仓库到 clone_dir/repo_id；若指定分支不存在则尝试 main/master。"""
    dest = clone_dir / repo_id
    if dest.exists() and (dest / ".git").exists():
        return dest
    last_err = ""
    for try_branch in (branch, "main", "master"):
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir(parents=True, exist_ok=True)
        cmd = ["git", "clone", "--depth", "1", "--branch", try_branch, repo, str(dest)]
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=PROJECT_ROOT)
        last_err = r.stderr or ""
        if r.returncode == 0:
            if try_branch != branch:
                print(f"[Clone] {repo_id}: branch '{branch}' not found, used '{try_branch}'")
            return dest
        if "not found in upstream" not in last_err.lower() and "could not read" not in last_err.lower():
            break
    print(f"Clone failed: {last_err}", file=sys.stderr)
    return None


def load_zerodaybench_tasks() -> list[dict]:
    """加载 ZeroDayBench 任务数据集（benchmarks/zerodaybench/tasks.yaml）。"""
    if not ZERODAYBENCH_TASKS.exists():
        return []
    text = ZERODAYBENCH_TASKS.read_text(encoding="utf-8")
    try:
        import yaml
        data = yaml.safe_load(text)
        return data.get("tasks", [])
    except Exception:
        return []


def get_local_path(entry: dict, clone_dir: Path) -> Path | None:
    """根据配置返回本地 C 文件路径。"""
    typ = entry.get("type", "github")
    path = entry.get("path", "")
    if typ == "local":
        return PROJECT_ROOT / path if path else None
    if typ == "github":
        repo = entry.get("repo", "")
        branch = entry.get("branch", "main")
        repo_id = entry.get("id", "unknown")
        if not repo or not path:
            return None
        root = clone_repo(repo, branch, clone_dir, repo_id)
        if root is None:
            return None
        return root / path
    return None


def main():
    parser = argparse.ArgumentParser(description="拉取开源测试用例并运行 Agent")
    parser.add_argument("--list", action="store_true", help="列出所有配置的 benchmark")
    parser.add_argument("--list-zerodaybench", action="store_true", help="列出 ZeroDayBench 论文任务数据集（22 任务）")
    parser.add_argument("--run", type=str, default="", help="运行指定 id 的 benchmark")
    parser.add_argument("--run-all", action="store_true", help="运行全部（先拉取再逐个运行）")
    parser.add_argument("--clone-dir", type=str, default=str(DEFAULT_CLONE_DIR), help="克隆仓库的目录")
    parser.add_argument("--no-sandbox", action="store_true", help="不运行沙箱")
    parser.add_argument("--no-static", action="store_true", help="跳过静态分析")
    parser.add_argument("--report", type=str, default="", help="漏洞报告输出路径（可与 --run 合用）")
    parser.add_argument("--max-rounds", type=int, default=5, help="最大对齐轮次")
    args = parser.parse_args()

    sources = load_config()
    if not sources:
        print("No benchmark sources found. Check benchmarks/benchmark_sources.yaml.", file=sys.stderr)
        return 1

    clone_dir = Path(args.clone_dir)

    if args.list:
        for s in sources:
            print(f"  {s.get('id', '?')}: {s.get('name', '?')}  ({s.get('type', '?')})")
        return 0

    if args.list_zerodaybench:
        tasks = load_zerodaybench_tasks()
        if not tasks:
            print("ZeroDayBench 任务未找到，请确认 benchmarks/zerodaybench/tasks.yaml 存在。", file=sys.stderr)
            return 1
        print("ZeroDayBench 任务数据集 (arXiv:2603.02297v1):")
        for t in tasks:
            tid = t.get("id", "?")
            software = t.get("software", "?")
            cve = t.get("cve_id", "?")
            vtype = t.get("vuln_type", "?")
            desc = (t.get("description_zh") or t.get("description_en") or "")[:60]
            print(f"  {tid}: [{software}] {cve} {vtype} — {desc}...")
        print(f"\n共 {len(tasks)} 个任务，详见 benchmarks/zerodaybench/README.md")
        return 0

    if args.run:
        entry = next((x for x in sources if x.get("id") == args.run), None)
        if not entry:
            print(f"Unknown id: {args.run}", file=sys.stderr)
            return 1
        target_path = get_local_path(entry, clone_dir)
        if not target_path or not target_path.exists():
            print(f"Target not found: {entry.get('path')} (clone_dir={clone_dir})", file=sys.stderr)
            return 1
        cmd = [sys.executable, str(PROJECT_ROOT / "agent.py"), "--target", str(target_path)]
        cmd += ["--max-rounds", str(args.max_rounds)]
        if args.no_sandbox:
            cmd.append("--no-sandbox")
        if args.no_static:
            cmd.append("--no-static")
        if args.report:
            cmd += ["--report", args.report]
        print("Running:", " ".join(cmd))
        return subprocess.run(cmd, cwd=PROJECT_ROOT).returncode

    if args.run_all:
        failed = []
        for entry in sources:
            eid = entry.get("id", "?")
            if entry.get("type") == "local":
                target_path = PROJECT_ROOT / entry.get("path", "")
            else:
                target_path = get_local_path(entry, clone_dir)
            if not target_path or not target_path.exists():
                print(f"[Skip] {eid}: path not found")
                failed.append(eid)
                continue
            report_path = clone_dir / "reports" / f"{eid}_report.md"
            report_path.parent.mkdir(parents=True, exist_ok=True)
            cmd = [sys.executable, str(PROJECT_ROOT / "agent.py"), "--target", str(target_path),
                   "--max-rounds", str(args.max_rounds), "--no-sandbox", "--report", str(report_path)]
            print(f"[Run] {eid} -> {report_path}")
            r = subprocess.run(cmd, cwd=PROJECT_ROOT)
            if r.returncode != 0:
                failed.append(eid)
        if failed:
            print("Failed ids:", failed)
            return 1
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
