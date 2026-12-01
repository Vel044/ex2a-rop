# 实验 2A：基于栈溢出的 ROP 利用（源码与复现材料）

> 《软件与系统安全》实验 2A
> 姓名：俞乐楠　学号：202628013229090
> 代码仓库：https://github.com/Vel044/ex2a-rop （`git push` 前的占位地址，见文末"仓库说明"）

本仓库复现了课堂上讲解的 6 道 ROP 题（ret2text / ret2shellcode / ret2syscall / ret2libc1~3），
并额外完成一道 CTF-Wiki **高级 ROP** 题：**ret2dlresolve（2015 XDCTF pwn200）**。

所有 exploit 都能在下面这套环境里一键跑通，`scripts/verify_all.sh` 的汇总结果是 **7 / 7**。

---

## 1. 快速开始

实验环境是一台 **32 位 x86 Linux**（`i386`）。在 Apple Silicon 的 Mac 上用 Docker 跑一个 `linux/amd64`
的 Ubuntu 22.04，里面带 `gcc-multilib / gdb / pwntools / ROPgadget / qemu-user`。

```bash
# 1) 构建实验镜像（只需一次，5~10 分钟；网络抖动时直接重跑，或用 APT_MIRROR 换源）
./docker/build.sh
# 网络不稳时：APT_MIRROR=mirrors.aliyun.com ./docker/build.sh

# 2) 进入实验容器（交互式，当前目录挂载为 /work）
./docker/shell.sh

# 3) 容器里：生成 ret2shellcode 需要的数据段可执行副本
python3 scripts/make_data_exec.py \
    challenges/ret2shellcode/ret2shellcode \
    challenges/ret2shellcode/ret2shellcode_exec

# 4) 跑单题（PROVE=1 表示拿到 shell 后自动执行 id 并校验）
python3 exploits/ret2text.py PROVE=1

# 5) 一键跑全部 7 题，日志写到 evidence/verify_all.log
bash scripts/verify_all.sh
```

不在容器里也可以经由宿主脚本执行单条命令：

```bash
./run.sh python3 exploits/ret2libc3.py PROVE=1
```

## 2. 目录结构

```text
.
├── README.md                    本文件
├── run.sh                       宿主侧执行一条命令（非交互，进容器跑）
├── docker/
│   ├── Dockerfile               Ubuntu 22.04 + 32 位工具链 + pwntools
│   ├── build.sh                 构建镜像 pwnlab:22.04
│   └── shell.sh                 进入交互式容器
├── .gitignore                   忽略 core dump / 生成物
├── challenges/                  靶程序（均为 32 位 ELF，来自 CTF-Wiki 官方题包）
│   ├── README.md                每个靶程序的来源与保护状态说明
│   ├── ret2text/                ret2text, ret2text.c
│   ├── ret2shellcode/           ret2shellcode, ret2shellcode.c
│   ├── ret2syscall/             rop, rop.c
│   ├── ret2libc1/               ret2libc1, ret2libc1.c
│   ├── ret2libc2/               ret2libc2, ret2libc.c
│   ├── ret2libc3/               ret2libc3, ret2libcGOT.c, libc.so
│   └── ret2dlresolve/           2015 XDCTF pwn200（partial RELRO 版）+ main.c
├── exploits/                    7 个 exploit，全部 python3 + pwntools
│   ├── ret2text.py
│   ├── ret2shellcode.py
│   ├── ret2syscall.py
│   ├── ret2libc1.py
│   ├── ret2libc2.py
│   ├── ret2libc3.py
│   └── ret2dlresolve.py         ← 高级 ROP 选做题
├── scripts/
│   ├── check_env.py             环境自检（内核 / glibc / .bss 是否可执行 …）
│   ├── recon.sh                 逐题体检：checksec + 关键反汇编 + 关键地址 + gadget
│   ├── verify_all.sh            一键跑 7 题 → evidence/verify_all.log
│   ├── make_data_exec.py        给数据段补执行位（ret2shellcode 用，见第 4 节）
│   └── gdb32.sh                 用 qemu gdbstub 调试 32 位目标（见第 4 节）
├── evidence/
│   ├── recon.log                体检输出（checksec/汇编/地址/gadget）
│   └── verify_all.log           7 道题全部拿 shell 的运行日志
└── writeup/
    ├── writeup.md               实验报告正文（原理 + 逐步利用过程 + 思考题）
    ├── figures/                 10 张插图：SVG 源 + PNG（make_figures.py 生成）
    ├── preamble.tex             LaTeX 版式：代码块折行、图表中文标题
    └── build_pdf.sh             重新生成 ../俞乐楠_..._report.pdf
```

## 3. 题目清单与结果

| # | 题目 | 保护 | 关键要素 | exploit 关键点 | 结果 |
|---|------|------|----------|----------------|------|
| 1 | ret2text | NX | `gets` 溢出；`secure()` 里有 `system("/bin/sh")` | 返回地址 → `0x0804863a` | ✅ shell |
| 2 | ret2shellcode | NX off | `gets` 溢出 + `strncpy(buf2, buf, 100)`；`buf2` 在 bss | shellcode 放 payload 开头，返回地址 → `buf2=0x0804a080` | ✅ shell |
| 3 | ret2syscall | NX | 静态链接、无 `system`，有 `"/bin/sh"` 字符串 | `pop eax/ecx/ebx/edx` gadget + `int 0x80` 调 `execve` | ✅ shell |
| 4 | ret2libc1 | NX | 有 `system@plt` 且有 `"/bin/sh"` | 伪造 system 栈帧 → `system@plt` + 假返回地址 + 参数字符串 | ✅ shell |
| 5 | ret2libc2 | NX | 有 `system@plt`，**无** `"/bin/sh"` | 先 `gets` 把 `"/bin/sh"` 写进 bss，再 `system(buf2)`；中间 `pop ebx;ret` 平栈 | ✅ shell |
| 6 | ret2libc3 | NX | `system` 与 `"/bin/sh"` **都没有** | `puts@plt` 泄 `__libc_start_main@got` → 算 libc 基址 → 二次 ROP 打 `system` | ✅ shell |
| 7 | ret2dlresolve | NX, Partial RELRO | 二进制里没有 `system`，也没有 libc 泄露点 | 在 bss 伪造 `Elf32_Rel/Elf32_Sym/strtab`，调 `plt0` 让动态链接器解析出 `system` | ✅ shell |

报告正文（19 页 PDF）在 `俞乐楠_202628013229090_ex2A_report.pdf`，
源文件是 `writeup/writeup.md`，插图在 `writeup/figures/`（SVG 源 + PNG，可用 `make_figures.py` 重画）。

统一的栈帧位置：`main`（或 `pwn200` 的 `vuln`）里 `buf` 位于 `ebp-0x6c`，
所以 `buf` → 返回地址的偏移是 **`0x6c + 4 = 0x70`（112）**；
第 6 题第二次跳回 `main` 时栈对齐变了，偏移是 **0x68**（详见 writeup 第 6 节）。

## 4. 两个环境相关的问题（重要）

**(1) ret2shellcode 为什么要 `make_data_exec.py`**

原题依赖一条历史行为：二进制带 `PT_GNU_STACK=RWE`（`-z execstack`），而**32 位进程**在真机上会被
内核打上 `READ_IMPLIES_EXEC` 人格，使所有可读页同时可执行，于是 `.bss` 里的 `buf2` 能执行 shellcode。

本实验跑在 Apple Silicon 上：32 位 ELF 由 qemu 转译运行，`READ_IMPLIES_EXEC` 不生效；`checksec` 仍显示 "NX disabled"（它只看 `GNU_STACK`），
但 `.bss` 实际只有 `RW`，直接跳 `buf2` 会 SIGSEGV（`evidence/` 里有对比实验）。
`scripts/make_data_exec.py` 只把该 `PT_LOAD` 的 `p_flags` 补上 `PF_X`（RW → RWX），
还原当年的内存权限，**漏洞本身和 payload 完全不变**。

**(2) 为什么 gdb 要套一层**

Apple Silicon 上 x86 进程是转译执行的，`ptrace` 不可用，直接 `gdb ./ret2text` 会报
`Couldn't get registers: Input/output error`。改用 qemu 自带的 gdbstub：

```bash
./scripts/gdb32.sh challenges/ret2text/ret2text \
    -ex "b *0x80486ae" -ex "c" -ex "p/x \$ebp" -ex "x/wx \$esp"
```

`0x80486ae` 是 `call gets` 的位置，此时 `[esp]` 就是 `buf` 的地址，`$ebp - buf` 就是 `0x6c`。
这个偏移在不同入口下会差 8 字节（`main` 第一次被 `call` 进来 vs 我们 `ret` 进去），第 6 题会用到。

## 5. 仓库说明

```bash
cd 俞乐楠_202628013229090_ex2A_src
git init && git add . && git commit -m "实验 2A：6 道基础 ROP + ret2dlresolve"
git remote add origin git@github.com:Vel044/ex2a-rop.git
git push -u origin main
```

> 提交实验前记得先把上面的占位地址换成你自己真实的仓库地址；助教要求"所有代码必须开源，GitHub/Gitee/GitLab 有完整记录"。
