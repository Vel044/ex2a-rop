#!/usr/bin/env bash
# 用 qemu-i386-static 的 gdbstub 调试 32 位目标（Apple Silicon 的 Docker 里 ptrace 用不了）
# 用法:
#   ./scripts/gdb32.sh challenges/ret2text/ret2text
#   ./scripts/gdb32.sh challenges/ret2text/ret2text -ex "b *0x80486ae" -ex c -ex "p/x \$ebp" -ex "x/wx \$esp"
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${1:?用法: gdb32.sh <bin> [gdb -ex ...]}"
shift || true

# 端口默认随机：上一次没退干净的 qemu 会占着 1234，导致新 qemu 起不来、gdb 连到僵死的旧桩
PORT="${PORT:-$(python3 -c 'import socket; s=socket.socket(); s.bind(("",0)); print(s.getsockname()[1]); s.close()')}"

LOG="$(mktemp /tmp/gdb32-qemu.XXXXXX.log)"
qemu-i386-static -g "$PORT" "$BIN" >"$LOG" 2>&1 &
QPID=$!
cleanup() { kill "$QPID" 2>/dev/null || true; }
trap cleanup EXIT

# 给桩 1 秒启动时间；顺便检查 qemu 没当场死掉（端口占用、路径错都会立刻退）
sleep 1
if ! kill -0 "$QPID" 2>/dev/null; then
    echo "qemu 启动失败，日志：$LOG" >&2
    cat "$LOG" >&2
    exit 1
fi

set +e
gdb-multiarch -q "$BIN" \
    -ex "set architecture i386" \
    -ex "set remotetimeout 20" \
    -ex "target remote localhost:$PORT" "$@"
RC=$?
set -e
if [ $RC -ne 0 ] && [ -s "$LOG" ]; then
    echo "--- qemu 日志 ---" >&2
    cat "$LOG" >&2
fi
exit $RC
