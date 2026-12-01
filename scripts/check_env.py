#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""实验环境自检：内核 / glibc / 32 位执行方式 / 内存可执行性。"""
import os
import platform
import subprocess
import sys


def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()
    except Exception as e:  # pragma: no cover
        return f"<{e}>"


print("=" * 70)
print("实验 2A 环境自检")
print("=" * 70)
print(f"内核      : {platform.release()}")
print(f"机器      : {platform.machine()}")
print(f"发行版    : {sh('cat /etc/os-release | grep PRETTY_NAME | cut -d= -f2')}")
print(f"glibc     : {sh('ldd --version | head -1')}")

# 32 位程序是怎么跑起来的：由 qemu 转译运行
print(f"32 位加载器: {os.path.realpath('/lib/i386-linux-gnu/ld-linux.so.2')}")
print("执行方式  : 32 位 ELF 由 qemu 转译运行；")
print("            所以直接 gdb ./binary 会报 'Couldn't get registers'，需用 scripts/gdb32.sh（qemu gdbstub）")

# 数据段是否可执行（ret2shellcode 的关键前提）
probe = "/tmp/_probe_exec.c"
with open(probe, "w") as f:
    f.write('#include <stdio.h>\nchar g[64];\nint main(){char*p=g;gets(p);((void(*)())p)();return 0;}\n')
subprocess.run("gcc -m32 -z execstack -fno-stack-protector -no-pie %s -o /tmp/_probe_exec" % probe,
               shell=True, capture_output=True)
p = subprocess.run("/tmp/_probe_exec", shell=True, input=b"\xb8\x01\x00\x00\x00\xcd\x80",
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
bss_exec = p.returncode == 1
print(f".bss 可执行: {'是' if bss_exec else '否（现代内核/容器的 READ_IMPLIES_EXEC 不生效）'}")
if not bss_exec:
    print("            -> ret2shellcode 需要先运行 scripts/make_data_exec.py 生成数据段可执行的副本")

import pwnlib
print(f"pwntools  : {pwnlib.__version__}")
print(f"ROPgadget : {sh('ROPgadget --version | head -1')}")
print("=" * 70)
