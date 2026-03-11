#!/usr/bin/env python3
"""
列出 OpenSSF CVE Benchmark 中的 CVE ID，用于选学与对照。
需先将仓库克隆到 benchmarks/cloned/ossf_cve_benchmark，或通过 --path 指定 CVEs 所在目录。

用法:
  python scripts/list_ossf_cves.py
  python scripts/list_ossf_cves.py --path path/to/ossf-cve-benchmark/CVEs
"""
from __future__ import annotations

import argparse
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CVES = PROJECT_ROOT / "benchmarks" / "cloned" / "ossf_cve_benchmark" / "CVEs"


def main() -> int:
    parser = argparse.ArgumentParser(description="列出 OSSF CVE Benchmark 中的 CVE ID")
    parser.add_argument(
        "--path",
        type=str,
        default=str(DEFAULT_CVES),
        help="CVEs 目录路径（默认: benchmarks/cloned/ossf_cve_benchmark/CVEs）",
    )
    args = parser.parse_args()
    cves_dir = Path(args.path)
    if not cves_dir.is_dir():
        print(f"目录不存在: {cves_dir}", file=__import__("sys").stderr)
        print("请先克隆: git clone https://github.com/ossf-cve-benchmark/ossf-cve-benchmark.git benchmarks/cloned/ossf_cve_benchmark", file=__import__("sys").stderr)
        return 1
    ids = sorted(d.name for d in cves_dir.iterdir() if d.is_dir() and d.name.startswith("CVE-"))
    if not ids:
        print("未找到 CVE 子目录（目录名应以 CVE- 开头）", file=__import__("sys").stderr)
        return 1
    print(f"共 {len(ids)} 个 CVE（OpenSSF CVE Benchmark）:")
    for cve_id in ids:
        print(f"  {cve_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
