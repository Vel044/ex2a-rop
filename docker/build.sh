#!/usr/bin/env bash
# 构建实验镜像（只在第一次或改了 Dockerfile 时需要）
# 网络慢/代理不稳时可以换源：
#   APT_MIRROR=mirrors.aliyun.com ./docker/build.sh
set -euo pipefail
cd "$(dirname "$0")"
docker build --platform linux/amd64 \
  --build-arg "APT_MIRROR=${APT_MIRROR:-}" \
  -t pwnlab:22.04 .
