#!/usr/bin/env bash
# 用 qemu-i386-static 的 gdbstub 调试 32 位目标（Apple Silicon 的 Docker 里 ptrace 用不了）
# 用法:
#   ./scripts/gdb32.sh challenges/ret2text/ret2text
#   ./scripts/gdb32.sh challenges/ret2text/ret2text -ex "b *0x80486ae" -ex c -ex "p/x \$ebp" -ex "x/wx \$esp"
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${1:?用法: gdb32.sh <bin> [gdb -ex ...]}"
shift || true
PORT="${PORT:-1234}"
qemu-i386-static -g "$PORT" "$BIN" >/dev/null 2>&1 &
QPID=$!
trap 'kill "$QPID" 2>/dev/null || true' EXIT
sleep 0.5
gdb-multiarch -q "$BIN" -ex "set architecture i386" -ex "target remote localhost:$PORT" "$@"
