#!/usr/bin/env bash
# 每个题目的体检：checksec + 关键反汇编 + 关键地址 + gadget
set -uo pipefail
cd "$(dirname "$0")/.."

hr() { printf '\n===== %s =====\n' "$1"; }

hr "环境"
python3 scripts/check_env.py

hr "ret2text"
pwn checksec challenges/ret2text/ret2text 2>/dev/null
objdump -d challenges/ret2text/ret2text --no-show-raw-insn | sed -n '/<secure>:/,/ret/p' | tail -8
objdump -d challenges/ret2text/ret2text --no-show-raw-insn | sed -n '/<main>:/,/ret/p' | grep -E "and|add .*esp|lea|gets"

hr "ret2shellcode"
pwn checksec challenges/ret2shellcode/ret2shellcode 2>/dev/null
nm challenges/ret2shellcode/ret2shellcode | grep -w buf2
readelf -lW challenges/ret2shellcode/ret2shellcode | grep -E "LOAD|GNU_STACK"

hr "ret2syscall"
pwn checksec challenges/ret2syscall/rop 2>/dev/null
grep -abo "/bin/sh" challenges/ret2syscall/rop
ROPgadget --binary challenges/ret2syscall/rop --only "pop|ret" 2>/dev/null | grep -E "pop eax ; ret$|pop ecx ; pop ebx ; ret$|pop edx ; ret$"
ROPgadget --binary challenges/ret2syscall/rop --only "int" 2>/dev/null | grep "int 0x80"

hr "ret2libc1"
pwn checksec challenges/ret2libc1/ret2libc1 2>/dev/null
objdump -d challenges/ret2libc1/ret2libc1 --no-show-raw-insn | grep -E "^080.*<system@plt>:"
grep -abo "/bin/sh" challenges/ret2libc1/ret2libc1

hr "ret2libc2"
pwn checksec challenges/ret2libc2/ret2libc2 2>/dev/null
nm challenges/ret2libc2/ret2libc2 | grep -w buf2
objdump -d challenges/ret2libc2/ret2libc2 --no-show-raw-insn | grep -E "^080.*<(gets|system)@plt>:"
ROPgadget --binary challenges/ret2libc2/ret2libc2 --only "pop|ret" 2>/dev/null | grep "pop ebx ; ret$"

hr "ret2libc3"
pwn checksec challenges/ret2libc3/ret2libc3 2>/dev/null
objdump -d challenges/ret2libc3/ret2libc3 --no-show-raw-insn | grep -E "^080.*<(puts|gets)@plt>:"
objdump -R challenges/ret2libc3/ret2libc3 | grep __libc_start_main
nm challenges/ret2libc3/ret2libc3 | grep -w main
python3 - <<'PY'
from pwn import *
libc = ELF("/lib/i386-linux-gnu/libc.so.6", checksec=False)
print("libc:", libc.path)
print("__libc_start_main =", hex(libc.symbols["__libc_start_main"]))
print("system            =", hex(libc.symbols["system"]))
print("/bin/sh           =", hex(next(libc.search(b"/bin/sh"))))
PY

hr "ret2dlresolve (2015 XDCTF pwn200)"
pwn checksec challenges/ret2dlresolve/32/partial-relro/main_partial_relro_32 2>/dev/null
objdump -d challenges/ret2dlresolve/32/partial-relro/main_partial_relro_32 --no-show-raw-insn | sed -n '/<vuln>:/,/ret/p'
readelf -dW challenges/ret2dlresolve/32/partial-relro/main_partial_relro_32 | grep -E "JMPREL|PLTREL|SYMTAB|STRTAB"
