#!/usr/bin/env python3
"""Каркас агента записи SSH-сессий (полная логика PTY/FS/TTL — в Б2)."""
import argparse
import os
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="JIT SSH session recorder")
    parser.add_argument("--grant-id", required=True)
    parser.add_argument("--admin", required=True)
    parser.add_argument("--server", required=True)
    parser.add_argument("--expires", type=int, required=True)
    args = parser.parse_args()

    orig_cmd = os.environ.get("SSH_ORIGINAL_COMMAND")
    if orig_cmd:
        proc = subprocess.run(["/bin/bash", "-lc", orig_cmd])
        return proc.returncode

    proc = subprocess.run(["/bin/bash", "-l"])
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
