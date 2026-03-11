#!/usr/bin/env python3
# Auto-generated PoC driver: compile target, feed payload, run.
import subprocess
import sys
from pathlib import Path

work_dir = Path(r'D:\\Code_development\\gitproduct\\zeroday_neural_symbolic\\sandbox_runs')
payload_path = work_dir / 'payload.bin'
target_source = 'D:\\Code_development\\gitproduct\\zeroday_neural_symbolic\\benchmarks\\cloned\\redis_sds\\src\\sds.c'

def main():
    if target_source and Path(target_source).exists():
        subprocess.run(['D:\common_tools\LLVM\bin\clang.EXE', '-o', str(work_dir / 'target_bin'), target_source], cwd=work_dir, check=True)
        exe = work_dir / 'target_bin'
    else:
        exe = work_dir / 'poc_main'
        subprocess.run(['D:\common_tools\LLVM\bin\clang.EXE', '-o', str(exe), str(work_dir / 'poc_main.c')], cwd=work_dir, check=True)
    payload = payload_path.read_bytes()
    p = subprocess.run([str(exe)], input=payload, capture_output=True, timeout=30, cwd=work_dir)
    print('return code:', p.returncode)
    if p.stderr:
        print('stderr:', p.stderr.decode(errors='replace'))
    return p.returncode

if __name__ == '__main__':
    sys.exit(main())