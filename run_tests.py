#!/usr/bin/python3 -I
"""离线测试入口：只运行内存模拟与 CLI 子进程，不调用 SSH、sudo 或账户工具。"""
import os
import sys

os.environ["MSUM_OFFLINE_TESTS"] = "1"
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
