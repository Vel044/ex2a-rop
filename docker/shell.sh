#!/usr/bin/env bash
# 进入实验容器（交互式 shell），当前目录挂到 /work
# 用法: ./docker/shell.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
exec docker run --rm -it --ulimit core=0 --platform linux/amd64 -v "$HERE:/work" -w /work pwnlab:22.04 bash
