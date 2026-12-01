# 靶程序说明

所有靶程序都来自 **CTF-Wiki 官方题包** <https://github.com/ctf-wiki/ctf-challenges>
（路径：`pwn/linux/user-mode/stackoverflow/`），只做了两处处理：

1. 去掉了 IDA 数据库（`.idb` / `.i64`）等无关大文件；
2. 给 `ret2shellcode` 额外生成了一个"数据段可执行"副本 `ret2shellcode_exec`
   （由 `scripts/make_data_exec.py` 生成，原因见根目录 README 第 4 节）。

| 目录 | 原题路径 | 说明 |
| --- | --- | --- |
| `ret2text/` | `ret2text/bamboofox-ret2text` | 只开 NX；`secure()` 里有 `system("/bin/sh")` |
| `ret2shellcode/` | `ret2shellcode/ret2shellcode-example` | NX off + `strncpy(buf2, buf, 100)` |
| `ret2syscall/` | `ret2syscall/bamboofox-ret2syscall` | 静态链接，含 `"/bin/sh"` 字符串 |
| `ret2libc1/` | `ret2libc/ret2libc1` | 有 `system@plt` 和 `"/bin/sh"` |
| `ret2libc2/` | `ret2libc/ret2libc2` | 有 `system@plt`，无 `"/bin/sh"` |
| `ret2libc3/` | `ret2libc/ret2libc3` | 无 `system`、无 `"/bin/sh"`；附带题包中的 `libc.so`（Ubuntu 16.04 版本，仅作参考） |
| `ret2dlresolve/` | `ret2dlresolve/2015-xdctf-pwn200` | 32 位版，保留 `partial/no/full-relro` 三个变体 |

> 题包里没有给出编译命令；从 `pwn checksec` 可以推断出这些程序都**没有**开 canary 和 PIE，
> `ret2shellcode` 带可执行栈（`-z execstack`），`ret2syscall` 是静态链接。
> 实际保护状态以 `evidence/recon.log` 里的 `checksec` 输出为准。

⚠️ 这些都是**故意留有漏洞**的教学程序，只在本实验容器里运行，不要放到任何联网环境。
