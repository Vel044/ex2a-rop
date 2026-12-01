#!/usr/bin/env bash
# 在本目录下用实验镜像执行一条命令（非交互，适合脚本/批量验证）
# 用法: ./run.sh python3 exploits/ret2text.py PROVE=1
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
exec docker run --rm --ulimit core=0 --platform linux/amd64 -v "$HERE:/work" -w /work pwnlab:22.04 "$@"
