# 实验 2A 环境：32 位 x86 Linux（Ubuntu 22.04 amd64，在 Apple Silicon 上由 Rosetta/qemu 模拟）
FROM --platform=linux/amd64 ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=Asia/Shanghai \
    LANG=C.UTF-8 \
    TERM=xterm-256color

# 国内网络慢或代理不稳时，可以用 --build-arg APT_MIRROR=mirrors.aliyun.com 换源
ARG APT_MIRROR=""

# ---------------------------------------------------------------- 1) 基础工具链
# 体积较小的先装：这一层失败时不会连带重下后面几百 MB 的 32 位库
RUN set -eux; \
    if [ -n "$APT_MIRROR" ]; then \
        sed -i "s|http://archive.ubuntu.com/ubuntu|http://${APT_MIRROR}/ubuntu|g; \
                s|http://security.ubuntu.com/ubuntu|http://${APT_MIRROR}/ubuntu|g" \
                /etc/apt/sources.list; \
    fi; \
    apt-get -o Acquire::Retries=10 -o Acquire::http::Timeout=30 update; \
    apt-get -o Acquire::Retries=10 -o Acquire::http::Timeout=30 install -y --no-install-recommends \
        build-essential gcc-multilib file binutils vim less git ca-certificates curl \
        python3 python3-pip python3-dev libssl-dev \
        gdb gdb-multiarch patchelf netcat-openbsd socat; \
    rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------- 2) 32 位运行/调试支持
# apt 偶发 5xx / 连接中断时，循环重试 3 次（每次失败先 update 再重试）
RUN set -eux; \
    dpkg --add-architecture i386; \
    for i in 1 2 3; do \
        apt-get -o Acquire::Retries=10 -o Acquire::http::Timeout=30 update && \
        apt-get -o Acquire::Retries=10 -o Acquire::http::Timeout=30 install -y --no-install-recommends \
            libc6:i386 libc6-dbg:i386 qemu-user-static && break; \
        echo ">>> apt 第 $i 次失败，5 秒后重试"; \
        sleep 5; \
    done; \
    dpkg -l | grep -q libc6:i386; \
    rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------- 3) pwntools
RUN python3 -m pip install --no-cache-dir --upgrade pip \
    && python3 -m pip install --no-cache-dir pwntools==4.13.1

WORKDIR /work
CMD ["/bin/bash"]
