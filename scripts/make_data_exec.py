#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
给 ELF32 可执行文件的数据段（可写 PT_LOAD）加上执行权限，生成 *-exec 副本。

为什么需要它？
  ret2shellcode 原题依赖这样的历史行为：二进制带 PT_GNU_STACK=RWE（即 -z execstack），
  而 32 位进程在真机上会被内核打上 READ_IMPLIES_EXEC 人格，导致所有"可读"页同时可执行，
  于是 .bss 里的 buf2 可以执行 shellcode。
  本实验环境是 Apple Silicon + Docker Desktop：内核没有 IA32 兼容层，32 位程序由
  binfmt + qemu-i386 用户态模拟运行，personality 不生效，.bss 只有 RW 权限。
  为了让实验复现"数据区可执行"的原意，这里只把该 PT_LOAD 的 p_flags 补上 PF_X，
  漏洞本身（gets 溢出 + strncpy 拷贝）与 payload 完全不变。

用法: python3 make_data_exec.py <input> <output>
"""
import struct
import sys

PF_X, PF_W, PF_R = 0x1, 0x2, 0x4


def patch(src: str, dst: str) -> None:
    data = bytearray(open(src, "rb").read())
    if data[:4] != b"\x7fELF":
        sys.exit("not an ELF file")
    if data[4] != 1:
        sys.exit("only ELF32 is supported")

    e_phoff = struct.unpack_from("<I", data, 0x1C)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x2A)[0]
    e_phnum = struct.unpack_from("<H", data, 0x2C)[0]

    changed = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
            "<IIIIIIII", data, off
        )
        if p_type == 1 and (p_flags & PF_W) and not (p_flags & PF_X):  # PT_LOAD && RW -> RWX
            struct.pack_into("<I", data, off + 24, p_flags | PF_X)
            changed.append((i, p_vaddr, p_memsz, p_flags, p_flags | PF_X))

    if not changed:
        sys.exit("no writable PT_LOAD found, nothing to do")

    with open(dst, "wb") as f:
        f.write(data)
    import os

    os.chmod(dst, 0o755)
    for i, vaddr, memsz, old, new in changed:
        print(f"PT_LOAD[{i}] vaddr={vaddr:#x} memsz={memsz:#x}: {old:#x} -> {new:#x} (RW -> RWX)")
    print(f"written: {dst}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    patch(sys.argv[1], sys.argv[2])
